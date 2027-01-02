// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { useEffect } from 'react';

const HEADINGS = 'h1, h2, h3, h4';
// Boxes a heading belongs to: a heading inside one names only what is in the same box.
const BOXES = '[data-slot="card"], section, aside, [role="alert"], [role="status"], [role="region"], [role="tabpanel"], [role="dialog"], [role="alertdialog"]';
const DIALOG = '[role="dialog"], [role="alertdialog"]';
const MARK = 'data-named-by-heading';
let generated = 0;

function boxesOf(el: Element, stop: Element): Element[] {
  const out: Element[] = [];
  for (let n = el.parentElement; n && n !== stop; n = n.parentElement) if (n.matches(BOXES)) out.push(n);
  return out;
}

/**
 * The heading that names `table`: the nearest heading above it whose boxes (card, section, tab panel, dialog) all
 * hold the table too, so a banner card's title above a table never names it. Null when there is none.
 */
export function headingFor(table: Element): HTMLElement | null {
  const region = table.closest(DIALOG) ?? table.closest('main') ?? table.ownerDocument.body;
  let found: HTMLElement | null = null;
  for (const h of region.querySelectorAll<HTMLElement>(HEADINGS)) {
    if (!(h.compareDocumentPosition(table) & Node.DOCUMENT_POSITION_FOLLOWING)) break;
    if (h.closest('table') || !h.textContent?.trim()) continue;
    if (h.closest(DIALOG) !== table.closest(DIALOG)) continue;
    if (boxesOf(h, region).every((box) => box.contains(table))) found = h;
  }
  return found;
}

/** Name every unnamed table and chart under `root` after its heading; one that already has a name keeps it. */
export function nameTables(root: ParentNode): void {
  for (const table of root.querySelectorAll('table, svg[role="application"]')) {
    const ours = table.hasAttribute(MARK);
    if (!ours && (table.hasAttribute('aria-label') || table.hasAttribute('aria-labelledby') || table.querySelector(':scope > caption'))) {
      continue;
    }
    const heading = headingFor(table);
    if (!heading) {
      if (ours) {
        table.removeAttribute('aria-labelledby');
        table.removeAttribute(MARK);
      }
      continue;
    }
    if (!heading.id) heading.id = `table-heading-${++generated}`;
    if (table.getAttribute('aria-labelledby') !== heading.id) table.setAttribute('aria-labelledby', heading.id);
    table.setAttribute(MARK, '');
  }
}

/**
 * Every table without a name takes the heading above it as its name.
 *
 * A screen reader's table list read "table, table, table" on 28 pages: only DataTable named its table, while the
 * shared Table and plain tables under a card title ("Site Ranking", "HA Resources", "Report archive") had no name.
 * Watches the whole document, so tables in tabs and dialogs that open later are named too. A chart that takes the
 * keyboard focus (the arrow keys go along its points) had no name either: "application".
 */
export function useTableNames(): void {
  useEffect(() => {
    let frame = 0;
    const schedule = () => {
      if (!frame) frame = requestAnimationFrame(() => { frame = 0; nameTables(document.body); });
    };
    schedule();
    const observer = new MutationObserver(schedule);
    observer.observe(document.body, { childList: true, subtree: true });
    return () => {
      observer.disconnect();
      cancelAnimationFrame(frame);
    };
  }, []);
}
