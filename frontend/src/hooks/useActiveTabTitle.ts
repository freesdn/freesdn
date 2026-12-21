// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { useEffect, type RefObject } from 'react';
import { setDocumentSection } from './useDocumentTitle';

/**
 * The tab's own words: count pills ("Ports 28", "Active Calls 3") and status dots read out to screen readers
 * (the site page's "Agent" tab says "Online") are not part of its name.
 */
export function tabName(tab: Element): string {
  const copy = tab.cloneNode(true) as Element;
  for (const el of Array.from(copy.querySelectorAll('*'))) {
    if (el.classList.contains('sr-only') || /^[\d\s.,+%]+$/.test(el.textContent ?? '')) el.remove();
  }
  return (copy.textContent ?? '').replace(/\s+/g, ' ').trim();
}

/**
 * The section a page's first tab bar has open, or null on its first (default) tab, which the page title already
 * names. Pages draw their tabs five different ways (PageTabs, URL tabs by hand, local state); all of them render
 * the shared Tabs, so the open tab is read from the page itself.
 */
export function activeSection(root: ParentNode): string | null {
  const list = root.querySelector('[role="tablist"]');
  if (!list) return activeMenuItem(root);
  const tabs = Array.from(list.querySelectorAll('[role="tab"]'));
  const open = tabs.find((t) => t.getAttribute('aria-selected') === 'true');
  if (!open || open === tabs[0]) return null;
  return tabName(open) || null;
}

/**
 * A page that switches sections with a side menu instead of tabs (Settings) marks the open one
 * `aria-current="page"`. Its first entry is the page's default view and adds nothing.
 */
function activeMenuItem(root: ParentNode): string | null {
  const current = root.querySelector('nav [aria-current="page"]');
  const nav = current?.closest('nav');
  if (!current || !nav) return null;
  if (nav.querySelector('a, button') === current) return null;
  return tabName(current) || null;
}

/** Keep the document title's section in step with the tab open in `rootRef`. */
export function useActiveTabTitle(rootRef: RefObject<HTMLElement | null>): void {
  useEffect(() => {
    const root = rootRef.current;
    if (!root) return;
    const sync = () => setDocumentSection(activeSection(root));
    sync();
    const observer = new MutationObserver(sync);
    observer.observe(root, { subtree: true, childList: true, attributes: true, attributeFilter: ['aria-selected', 'aria-current'] });
    return () => {
      observer.disconnect();
      setDocumentSection(null);
    };
  }, [rootRef]);
}
