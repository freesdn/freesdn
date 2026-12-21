// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { useEffect, type RefObject } from 'react';
import { useNavigationType } from 'react-router-dom';

/**
 * When a page change takes the focused element away, focus moves to the main content.
 *
 * Opening a phone card, a table row or an in-page link with the keyboard left focus on an element the new page
 * no longer has: it fell to the document body, a screen reader announced nothing, and the next Tab started again
 * from the top bar. Focus that is still somewhere (a sidebar link, the top bar's search) stays where it is.
 */
export function useFocusOnPageChange(pageKey: string, mainRef: RefObject<HTMLElement | null>): void {
  const navigationType = useNavigationType();
  useEffect(() => {
    if (navigationType === 'POP') return;
    const main = mainRef.current;
    if (!main) return;
    // The leaving page stays on screen for its exit animation; wait until its focused element is gone.
    let frame = 0;
    const started = performance.now();
    const check = () => {
      const active = document.activeElement;
      if (!active || active === document.body) {
        main.focus({ preventScroll: true });
        return;
      }
      if (main.contains(active) && active !== main && performance.now() - started < 1500) {
        frame = requestAnimationFrame(check);
      }
    };
    frame = requestAnimationFrame(check);
    return () => cancelAnimationFrame(frame);
    // Only a new page counts, not every render of the same one.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [pageKey]);
}
