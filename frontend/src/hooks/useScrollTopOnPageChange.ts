// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { useEffect } from 'react';
import { useLocation, useNavigationType } from 'react-router-dom';

// Where each history entry was scrolled to, by location key, so Back and Forward return there.
const positions = new Map<string, number>();

/**
 * A link to another page opens it at the top; Back and Forward return to where that page was.
 *
 * The window kept the previous page's scroll, so a phone opened from far down the phone list showed its detail
 * page 378px down, past its header and tabs, and the sidebar's Devices link opened the inventory partway down.
 * The browser's own restore could not help: the page transition renders the returning page a moment later, after
 * the browser had already clamped the scroll to the leaving page. A tab or filter change inside a page (same
 * `pageKey`) and a link to an anchor (`#id`) keep the scroll.
 */
export function useScrollTopOnPageChange(pageKey: string): void {
  const navigationType = useNavigationType();
  const { key, hash } = useLocation();

  useEffect(() => {
    if ('scrollRestoration' in window.history) window.history.scrollRestoration = 'manual';
  }, []);

  // Remember this entry's scroll as the user moves.
  useEffect(() => {
    const save = () => positions.set(key, window.scrollY);
    window.addEventListener('scroll', save, { passive: true });
    return () => window.removeEventListener('scroll', save);
  }, [key]);

  useEffect(() => {
    if (hash) return;
    if (navigationType !== 'POP') {
      window.scrollTo({ top: 0, left: 0, behavior: 'instant' });
      return;
    }
    const target = positions.get(key);
    if (!target) return;
    // The returning page grows as it renders and loads; try until it is tall enough, for up to two seconds.
    let frame = 0;
    const started = performance.now();
    const restore = () => {
      window.scrollTo({ top: target, left: 0, behavior: 'instant' });
      if (Math.abs(window.scrollY - target) > 2 && performance.now() - started < 2000) {
        frame = requestAnimationFrame(restore);
      }
    };
    restore();
    return () => cancelAnimationFrame(frame);
    // Only a new page counts, not every render of the same one.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [pageKey]);
}
