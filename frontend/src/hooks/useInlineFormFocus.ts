// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { useEffect, useRef, type RefObject } from 'react';

const FIELDS = 'input:not([type="hidden"]), select, textarea, [role="combobox"]';

/**
 * A form that opens in the page switches off or replaces the button that opened it, and the keyboard focus was gone
 * with the button. The form gets the focus when it opens: its first field, or the element of the ref itself when that
 * can hold the focus (`tabIndex={-1}`, for something to read first). The button gets it back when the form closes.
 *
 * `open` may also name the step that is open: each new step gets the focus.
 */
export function useInlineFormFocus<Form extends HTMLElement>(
  open: string | boolean,
  opener: RefObject<HTMLElement | null>,
): RefObject<Form | null> {
  const form = useRef<Form>(null);
  const last = useRef(open);
  useEffect(() => {
    if (last.current === open) return;
    last.current = open;
    if (open) {
      const start = form.current;
      (start?.hasAttribute('tabindex') ? start : start?.querySelector<HTMLElement>(FIELDS))?.focus();
      return;
    }
    if (!document.activeElement || document.activeElement === document.body) opener.current?.focus();
  }, [open, opener]);
  return form;
}
