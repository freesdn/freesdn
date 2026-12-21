// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { useEffect } from 'react';

const CONTROLS = 'button, a[href], [role="button"]';
const MARK = 'data-hint-from-label';

/** Text a sighted user sees on the control: everything but icons and screen-reader-only text. */
function visibleText(el: Element): string {
  let text = '';
  for (const node of el.childNodes) {
    if (node.nodeType === Node.TEXT_NODE) text += node.textContent ?? '';
    else if (node instanceof Element && !node.matches('svg, img, .sr-only')) text += visibleText(node);
  }
  return text.trim();
}

/** A Radix tooltip trigger already shows its own hint: open state, but no popup or expanded state. */
function isTooltipTrigger(el: Element): boolean {
  const state = el.getAttribute('data-state');
  return (
    (state === 'closed' || state === 'delayed-open' || state === 'instant-open') &&
    !el.hasAttribute('aria-haspopup') &&
    !el.hasAttribute('aria-expanded')
  );
}

function accessibleName(el: Element): string {
  const label = el.getAttribute('aria-label')?.trim();
  if (label) return label;
  const ids = el.getAttribute('aria-labelledby');
  if (ids) {
    const text = ids.split(/\s+/).map((id) => el.ownerDocument.getElementById(id)?.textContent?.trim() ?? '').join(' ').trim();
    if (text) return text;
  }
  return [...el.querySelectorAll('.sr-only')].map((n) => n.textContent?.trim() ?? '').join(' ').trim();
}

/** Give every icon-only control under `root` its accessible name as a hover hint, unless it has one already. */
export function hintIconButtons(root: ParentNode): void {
  for (const el of root.querySelectorAll<HTMLElement>(CONTROLS)) {
    const ours = el.hasAttribute(MARK);
    if (!ours && el.hasAttribute('title')) continue;
    const name = !el.querySelector('svg, img') || visibleText(el) || isTooltipTrigger(el) ? '' : accessibleName(el);
    if (name) {
      if (el.title !== name) el.title = name;
      el.setAttribute(MARK, '');
    } else if (ours) {
      el.removeAttribute('title');
      el.removeAttribute(MARK);
    }
  }
}

/**
 * Icon-only buttons show their name on hover.
 *
 * Hundreds of icon-only controls (each row's "More actions", pagination, the sidebar's collapse button, delete,
 * download, the tab scroll arrows) carried a name for screen readers but showed a sighted user nothing on hover, so
 * a trash can or a chevron had to be guessed. A control with its own title or tooltip keeps it; the hint follows a
 * name that changes (Collapse sidebar / Expand sidebar). Watches the whole document, dialogs included.
 */
export function useIconButtonHints(): void {
  useEffect(() => {
    let frame = 0;
    const schedule = () => {
      if (!frame) frame = requestAnimationFrame(() => { frame = 0; hintIconButtons(document.body); });
    };
    schedule();
    const observer = new MutationObserver(schedule);
    observer.observe(document.body, { childList: true, subtree: true, attributes: true, attributeFilter: ['aria-label', 'data-state'] });
    return () => {
      observer.disconnect();
      cancelAnimationFrame(frame);
    };
  }, []);
}
