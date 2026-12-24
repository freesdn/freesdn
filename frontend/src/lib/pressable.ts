import type { KeyboardEvent, MouseEvent } from 'react';

/**
 * Keyboard reach for a hand-built clickable card or row: it takes focus and Enter or Space runs the same action as
 * a click (the shared DataTable does the same for clickable rows).
 *
 * `role: 'button'` is only right when the element holds no other control; a card or row with buttons or links
 * inside passes `{ role: null }` and stays a focusable group. `expanded` is for one that opens and closes a part below.
 */
export function pressable(
  onActivate: (() => void) | undefined,
  { role = 'button', expanded }: { role?: 'button' | null; expanded?: boolean } = {},
): { role?: 'button'; tabIndex?: number; 'aria-expanded'?: boolean; onKeyDown?: (e: KeyboardEvent<HTMLElement>) => void } {
  if (!onActivate) return {};
  return {
    ...(role ? { role } : {}),
    tabIndex: 0,
    ...(expanded === undefined ? {} : { 'aria-expanded': expanded }),
    onKeyDown: (e) => {
      // Keys typed on a control inside the card belong to that control.
      if (e.target !== e.currentTarget) return;
      if (e.key === 'Enter' || e.key === ' ') {
        e.preventDefault();
        onActivate();
      }
    },
  };
}

/** Focus ring for a pressable card or row. */
export const PRESSABLE_FOCUS =
  'focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-2 focus-visible:ring-offset-background';

/** Focus ring for a pressable table row (inset, so the table border does not clip it). */
export const PRESSABLE_ROW_FOCUS =
  'focus-visible:outline-none focus-visible:bg-muted/40 focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring';

/** Ctrl/Cmd-, Shift- or middle-click: the person asked for a new tab, as they would on a link. */
export function isNewTabClick(event: MouseEvent<HTMLElement>): boolean {
  return event.button === 1 || event.ctrlKey || event.metaKey || event.shiftKey;
}

/** Controls inside a card or row keep their own clicks. */
const INNER_CONTROL =
  'button, a[href], input, select, textarea, label, [role="menuitem"], [role="menu"], [role="checkbox"], [role="switch"], [data-row-click-ignore]';

function fromInnerControl(event: MouseEvent<HTMLElement>): boolean {
  const target = event.target;
  if (!(target instanceof Element) || target === event.currentTarget) return false;
  const control = target.closest(INNER_CONTROL);
  return !!control && control !== event.currentTarget && event.currentTarget.contains(control);
}

/**
 * A hand-built card or row that opens a page: click, Enter and Space open `href` here; Ctrl/Cmd-, Shift- and
 * middle-click open it in a new tab, which a card (not a link) could not do. Pass the router's `navigate`.
 */
export function opensPage(
  href: string,
  navigate: (to: string) => void,
  options: { role?: 'button' | null } = {},
): ReturnType<typeof pressable> & {
  onClick: (e: MouseEvent<HTMLElement>) => void;
  onAuxClick: (e: MouseEvent<HTMLElement>) => void;
} {
  return {
    ...pressable(() => navigate(href), options),
    onClick: (e) => {
      if (fromInnerControl(e)) return;
      if (isNewTabClick(e)) window.open(href, '_blank', 'noopener');
      else navigate(href);
    },
    onAuxClick: (e) => {
      if (e.button !== 1 || fromInnerControl(e)) return;
      e.preventDefault();
      window.open(href, '_blank', 'noopener');
    },
  };
}
