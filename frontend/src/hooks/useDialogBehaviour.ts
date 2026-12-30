// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { useCallback, type DOMAttributes } from 'react';
import { useKeepTypedInput } from './useKeepTypedInput';
import { useReturnFocus } from './useReturnFocus';
import { dropClicksWhileClosing } from '@/lib/closingClicks';

type Prevented = { preventDefault: () => void; target?: EventTarget | null; defaultPrevented?: boolean };

// A field the user types into first. Checkboxes, radios and read-only fields are left to Radix's own order.
const TEXT_FIELD = [
  'input:not([type=hidden]):not([type=checkbox]):not([type=radio]):not([type=button]):not([type=submit])',
  'textarea',
].map((f) => `${f}:not([disabled]):not([readonly])`).join(', ');

/** The first text field the dialog shows on opening, without scrolling, or null. */
export function firstVisibleField(box: HTMLElement): HTMLElement | null {
  const frame = box.getBoundingClientRect();
  for (const field of box.querySelectorAll<HTMLElement>(TEXT_FIELD)) {
    if (!field.getClientRects().length) continue;
    const rect = field.getBoundingClientRect();
    // jsdom has no layout (all zero): accept there; in a browser the field must sit inside the dialog's frame.
    if (frame.height && rect.bottom > frame.bottom) return null;
    return field;
  }
  return null;
}

type InputHandler = DOMAttributes<HTMLDivElement>['onInputCapture'];

interface Own<O extends Prevented, F extends Prevented> {
  onInputCapture?: InputHandler;
  onInteractOutside?: (event: O) => void;
  onOpenAutoFocus?: (event: F) => void;
  onCloseAutoFocus?: (event: F) => void;
}

/**
 * The shared behaviour of the app's dialog, sheet and alert dialog content: typed work survives a stray click
 * outside (`useKeepTypedInput`; not for alert dialogs, which never close on one), and focus returns to the row
 * menu's button when the dialog came from one (`useReturnFocus`). The content components outlive each opening, so
 * both take their state as the dialog opens. The caller's own handlers still run. A click while it fades out does
 * nothing (`dropClicksWhileClosing`).
 *
 * `focusField` (centred dialogs): opening puts focus in the first text field it shows. Radix focused the first
 * focusable element, which in 7 of 64 Add/New dialogs was Cancel, "Discover Device" beside the empty IP field, a
 * mode tab or a maturity badge (whose tooltip then popped up). A dialog that places focus itself keeps that.
 */
export function useDialogBehaviour<O extends Prevented, F extends Prevented>(
  own: Own<O, F>,
  { keepTyped = true, focusField = false }: { keepTyped?: boolean; focusField?: boolean } = {},
) {
  const { onInputCapture, onInteractOutside, onOpenAutoFocus, onCloseAutoFocus } = own;
  const keep = useKeepTypedInput<O>({ onInputCapture, onInteractOutside });
  const focus = useReturnFocus<F>(onCloseAutoFocus);
  const { reset } = keep;
  const { capture } = focus;
  const handleOpen = useCallback(
    (event: F) => {
      reset();
      capture(event.target instanceof Element ? event.target : null);
      onOpenAutoFocus?.(event);
      if (!focusField || event.defaultPrevented || !(event.target instanceof HTMLElement)) return;
      const field = firstVisibleField(event.target);
      if (!field) return;
      field.focus({ preventScroll: true });
      // A field in a fieldset that is off (read-only mode) takes no focus: then Radix places it, or the keyboard
      // stayed on the page behind the dialog.
      if (document.activeElement === field) event.preventDefault();
    },
    [reset, capture, onOpenAutoFocus, focusField],
  );
  return {
    ...(keepTyped ? keep.handlers : { onInputCapture, onInteractOutside }),
    onOpenAutoFocus: handleOpen,
    onCloseAutoFocus: focus.onCloseAutoFocus,
    onClickCapture: dropClicksWhileClosing,
  };
}
