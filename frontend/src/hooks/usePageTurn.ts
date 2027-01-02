// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { useLayoutEffect, useRef, useState, type RefObject } from 'react';

/**
 * For a list whose rows stay while the next page loads (lib/paging.ts, `keepWhilePaging`). `waiting` is the query's
 * `isPlaceholderData`.
 *
 * The first value is the page whose rows are shown. The buttons and the text beside them go by it, not by the page that
 * was asked for: "Next" went off while the last page was still loading, and the keyboard focus with it.
 *
 * The second goes on the list: a new page starts at its top, not where the page before was left. Who turned the page
 * with the keyboard keeps the button in view.
 */
export function usePageTurn<P extends string | number, E extends HTMLElement = HTMLDivElement>(
  page: P,
  waiting: boolean,
): [P, RefObject<E | null>] {
  const [kept, setKept] = useState(page);
  const shown = waiting ? kept : page;
  if (kept !== shown) setKept(shown);

  const list = useRef<E>(null);
  const before = useRef(shown);
  useLayoutEffect(() => {
    if (before.current === shown) return;
    before.current = shown;
    const held = document.activeElement;
    if (!list.current || (held && held !== document.body && held.matches(':focus-visible'))) return;
    if (list.current.getBoundingClientRect().top < 0) list.current.scrollIntoView({ block: 'start' });
  }, [shown]);

  return [shown, list];
}
