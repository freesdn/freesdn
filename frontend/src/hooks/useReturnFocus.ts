// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { useCallback, useRef } from 'react';
import { FOCUS_PLACE, isFocusable, isShown, type Focusable } from '@/lib/focusPlace';

type CloseFocusEvent = { preventDefault: () => void };

interface Origin {
  element: Element | null;
  /** The button that opened the menu the dialog came from, when it came from one. */
  menuTriggerId: string | null;
  /** Its name (or the focused control's), to find it again when its row re-rendered while the dialog was open. */
  menuTriggerLabel: string | null;
}

const NO_ORIGIN: Origin = { element: null, menuTriggerId: null, menuTriggerLabel: null };

function menuTriggerOf(menu: Element, doc: Document): { id: string | null; label: string | null } {
  const id = menu.getAttribute('aria-labelledby')?.split(/\s+/)[0] ?? null;
  return { id, label: (id && doc.getElementById(id)?.getAttribute('aria-label')) || null };
}

// The last menu focus was in. A menu item that opens a dialog closes its menu first, so by the time the dialog
// renders focus is often on the page body and the menu item is gone; this still says which menu it was.
let lastMenu: { id: string | null; label: string | null; at: number } | null = null;
// The last few elements focus went to, and the one focus left as it last entered a dialog. A field with autoFocus
// takes focus as the dialog mounts, and Radix then skips its open auto-focus (focus is already inside), so the
// dialog's open hook never runs: the element focus left on the way in opened it.
let recent: Element[] = [];
let lastOpener: Element | null = null;
if (typeof document !== 'undefined') {
  document.addEventListener(
    'focusin',
    (event) => {
      // The place that holds the focus while the page is away opened nothing.
      if (!(event.target instanceof Element) || event.target.hasAttribute(FOCUS_PLACE)) return;
      const menu = event.target.closest('[role="menu"]');
      if (menu) lastMenu = { ...menuTriggerOf(menu, document), at: performance.now() };
      const dialog = event.target.closest('[role="dialog"], [role="alertdialog"]');
      const before = recent[recent.length - 1];
      // Focus that came from nowhere (the body) has no opener to go back to.
      if (dialog && before && !dialog.contains(before)) lastOpener = before.isConnected && before !== document.body ? before : null;
      recent = [...recent.filter((e) => e !== event.target), event.target].slice(-8);
    },
    true,
  );
  // Focus going nowhere fires no focusin: note the body, or the last focused element (a search field long ago)
  // would pass for the opener of a dialog opened by a click on something that takes no focus (review 2026-12-19).
  // A dialog whose code loads at its first opening hides the page until it is there, and the browser takes the focus
  // from the button that opens it: that button is still the opener (walk of 2026-12-30, "Adopt device").
  document.addEventListener(
    'focusout',
    (event) => {
      const hidden = isFocusable(event.target) && event.target.isConnected && !isShown(event.target);
      if ((event as FocusEvent).relatedTarget === null && !hidden) recent = [...recent.filter((e) => e !== document.body), document.body].slice(-8);
    },
    true,
  );
}

/** The element focus left as it last entered a dialog (see above), while it is still on the page. */
export function lastDialogOpener(): Element | null {
  return lastOpener && lastOpener.isConnected ? lastOpener : null;
}

/**
 * What had focus as the dialog opened, and the trigger of the menu it came from. `content` is the opening dialog:
 * focus already inside it (an autoFocus field) did not open it, so the last element outside it did.
 */
export function focusOrigin(doc: Document = document, content?: Element | null): Origin {
  let element = doc.activeElement;
  if (content && element && content.contains(element)) {
    element = [...recent].reverse().find((e) => e.isConnected && !content.contains(e)) ?? null;
    if (element === doc.body) element = null;
  } else if (element?.hasAttribute(FOCUS_PLACE)) {
    const opener = recent[recent.length - 1];
    if (opener?.isConnected && opener !== doc.body) element = opener;
  }
  const menu = element?.closest('[role="menu"]');
  if (menu) {
    const { id, label } = menuTriggerOf(menu, doc);
    return { element, menuTriggerId: id, menuTriggerLabel: label };
  }
  // Focus already left the closed menu for the body: the menu it was in a moment ago.
  if ((!element || element === doc.body) && lastMenu && performance.now() - lastMenu.at < 1000) {
    return { element, menuTriggerId: lastMenu.id, menuTriggerLabel: lastMenu.label };
  }
  // The page is hidden at this moment, and nothing holds the focus yet.
  if (!element || element === doc.body) {
    const opener = recent[recent.length - 1];
    if (isFocusable(opener) && opener.isConnected && !isShown(opener)) element = opener;
  }
  // Focus may be back on the menu button already: find it again by its name if its row re-renders.
  return { element, menuTriggerId: null, menuTriggerLabel: element?.getAttribute('aria-label') || null };
}

/**
 * Where focus goes when the dialog closes; null keeps Radix's own choice. The element that had focus as the dialog
 * opened, while it is still on the page: Radix itself gives focus back only to a DialogTrigger, and most dialogs
 * here open from state (a toolbar button's onClick, a row menu item), so without this focus fell to the body.
 */
export function returnTarget(origin: Origin, doc: Document = document): Focusable | null {
  const { element, menuTriggerId, menuTriggerLabel } = origin;
  if (isFocusable(element) && element.isConnected && element !== doc.body) return element;
  const byId = menuTriggerId ? doc.getElementById(menuTriggerId) : null;
  if (byId instanceof HTMLElement) return byId;
  if (!menuTriggerLabel) return null;
  const name = CSS.escape(menuTriggerLabel);
  const byLabel = doc.querySelector(`main [aria-label="${name}"], [role="dialog"] [aria-label="${name}"]`);
  return byLabel instanceof HTMLElement ? byLabel : null;
}

/**
 * A dialog opened from a row menu gives focus back to the menu's button when it closes.
 *
 * Edit, Delete, View Details and the rest open from a row's "More actions" menu. Radix returns focus to the element
 * that had it when the dialog opened: the menu item, gone with its menu, or already the page body. Focus fell to
 * the body on 36 pages, and the next Tab started again from the top bar. When that element is gone, focus now goes
 * to the menu's button, found again by its name when the row re-rendered meanwhile. Anything still on the page (a
 * toolbar button) gets focus back too: Radix does that only for a DialogTrigger, and a dialog opened from state
 * has none. A page that places focus itself keeps that choice.
 */
export function useReturnFocus<E extends CloseFocusEvent>(
  own?: (event: E) => void,
): { capture: (content?: Element | null) => void; onCloseAutoFocus: (event: E) => void } {
  const origin = useRef<Origin>(NO_ORIGIN);
  // Call as the dialog opens (its open auto-focus, before focus moves inside): the shared content component
  // outlives each opening, so the origin is taken then, not when the component first rendered.
  const capture = useCallback((content?: Element | null) => {
    origin.current = focusOrigin(document, content);
  }, []);
  const onCloseAutoFocus = useCallback(
    (event: E) => {
      own?.(event);
      // Each opening captures its own origin; one that captured none (an autoFocus field) uses the element focus
      // left on its way into the dialog.
      const captured = origin.current;
      origin.current = NO_ORIGIN;
      if ((event as { defaultPrevented?: boolean }).defaultPrevented) return;
      const target = returnTarget(captured === NO_ORIGIN ? { ...NO_ORIGIN, element: lastDialogOpener() } : captured);
      if (!target) return;
      event.preventDefault();
      target.focus({ preventScroll: true });
    },
    [own],
  );
  return { capture, onCloseAutoFocus };
}
