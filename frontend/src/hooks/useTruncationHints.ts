// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { useEffect } from 'react';

const MARK = 'data-hint-from-truncation';
/** How far up from the pointer to look for the clipped text (a span inside a cell inside a row). */
const DEPTH = 4;

function isClipped(el: HTMLElement): boolean {
  const cs = getComputedStyle(el);
  const ellipsis = cs.textOverflow === 'ellipsis' && cs.overflowX !== 'visible';
  const clamped = cs.webkitLineClamp !== 'none' && cs.webkitLineClamp !== '' && cs.webkitLineClamp !== undefined;
  if (!ellipsis && !clamped) return false;
  return ellipsis ? el.scrollWidth > el.clientWidth + 1 : el.scrollHeight > el.clientHeight + 1;
}

/** Whether the element or a close ancestor already says something on hover. */
function hasOwnHint(el: HTMLElement): boolean {
  for (let n: HTMLElement | null = el, i = 0; n && i < DEPTH; n = n.parentElement, i++) {
    if (n.hasAttribute('title') && !n.hasAttribute(MARK)) return true;
  }
  return false;
}

/** On hover, give clipped text its full value as a `title`, unless it already has a hint. */
export function hintTruncatedText(target: EventTarget | null): void {
  let el = target instanceof HTMLElement ? target : null;
  for (let i = 0; el && i < DEPTH; el = el.parentElement, i++) {
    const ours = el.hasAttribute(MARK);
    if (!ours && el.hasAttribute('title')) return;
    if (isClipped(el)) {
      if (!ours && hasOwnHint(el)) return;
      const text = (el.innerText || el.textContent || '').replace(/\s+/g, ' ').trim();
      if (text && el.title !== text) {
        el.title = text;
        el.setAttribute(MARK, '');
      }
      return;
    }
    if (ours) {
      // It fits now (a wider window): drop the hint we added.
      el.removeAttribute('title');
      el.removeAttribute(MARK);
    }
  }
}

/**
 * Text cut off with an ellipsis shows its full value on hover.
 *
 * Device names on /health, certificate subjects and fingerprints, camera names on the wall, event lines and
 * firmware strings on a phone were cut to "HQ-IDF3-SW-0..." with no way to read the rest short of widening the
 * window (95 such texts on 18 pages at 1440 and 390). Like the icon-button hints, one shell-wide listener covers
 * them: hovering clipped text gives it a `title` with the whole value; text with its own title or tooltip keeps it.
 * Checked at hover time, so it follows the current width.
 */
export function useTruncationHints(): void {
  useEffect(() => {
    const onOver = (e: PointerEvent) => hintTruncatedText(e.target);
    document.addEventListener('pointerover', onOver, { passive: true });
    return () => document.removeEventListener('pointerover', onOver);
  }, []);
}
