// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { useEffect, useRef, type RefObject } from 'react';

/**
 * A page's search text, remembered for its place in the browser history.
 *
 * Search boxes kept their text in memory only: open a row from a filtered list and press Back, or reload, and the
 * list came back unfiltered with an empty box. The text is now kept per history entry (the router's own entry key
 * in `history.state`, which survives Back, Forward and reload), so Back returns to the list as it was left, while
 * a fresh visit from the menu (a new entry) starts empty. Boxes inside dialogs and pop-overs are not remembered.
 */
export const PREFIX = 'freesdn:search:';

export function entryKey(): string {
  const state = window.history.state as { key?: unknown } | null;
  return typeof state?.key === 'string' ? state.key : 'default';
}

/**
 * The first page of a document (a typed address or a bookmark) has no router key and shares `default` (the key is
 * left alone: the scroll memory files positions under it). A newly opened document forgets what `default` held, so
 * a typed address starts empty; a reload or Back into this document keeps it.
 */
function forgetDefaultOnNewDocument(): void {
  try {
    const nav = performance.getEntriesByType?.('navigation')[0] as PerformanceNavigationTiming | undefined;
    if (nav && nav.type !== 'navigate') return;
    for (let i = window.sessionStorage.length - 1; i >= 0; i--) {
      const k = window.sessionStorage.key(i);
      if (k?.startsWith(`${PREFIX}default:`)) window.sessionStorage.removeItem(k);
    }
  } catch {
    // No storage: nothing to forget.
  }
}
if (typeof window !== 'undefined') forgetDefaultOnNewDocument();

function storageKey(el: HTMLElement, label: string, entry: string): string {
  const same = [...document.querySelectorAll<HTMLElement>('[data-remembered-search]')].filter(
    (n) => n.dataset.rememberedSearch === label,
  );
  return `${PREFIX}${entry}:${label}:${Math.max(0, same.indexOf(el))}`;
}

export function read(key: string): string | null {
  try {
    return window.sessionStorage.getItem(key);
  } catch {
    return null;
  }
}

export function write(key: string, value: string): void {
  try {
    if (value) window.sessionStorage.setItem(key, value);
    else window.sessionStorage.removeItem(key);
  } catch {
    // Storage full or blocked: the search still works, it just is not remembered.
  }
}

/** At the end of a session: the Back button showed the next person what the one before had searched for. */
export function forgetSearches(): void {
  try {
    for (const key of Object.keys(window.sessionStorage)) if (key.startsWith(PREFIX)) window.sessionStorage.removeItem(key);
  } catch {
    // No storage: nothing to forget.
  }
}

export function useRememberedSearch(
  ref: RefObject<HTMLElement | null>,
  label: string,
  value: string,
  onChange: (value: string) => void,
): void {
  const key = useRef<string | null>(null);
  const restore = useRef(onChange);
  restore.current = onChange;

  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    if (key.current === null) {
      if (el.closest('[role="dialog"], [role="alertdialog"], [data-radix-popper-content-wrapper]')) {
        key.current = '';
        return;
      }
      key.current = storageKey(el, label, entryKey());
      const saved = read(key.current);
      if (saved && !value) {
        restore.current(saved);
        return;
      }
    }
    if (key.current) write(key.current, value);
  }, [ref, label, value]);
}
