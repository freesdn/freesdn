// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { useEffect, type RefObject } from 'react';
import { FOCUS_PLACE, isFocusable, isShown, type Focusable } from '@/lib/focusPlace';

/** What a second press of Enter would run. The focus never lands there by itself, nor inside it. */
const CONTROL = 'a[href], button, input, select, textarea, summary, [role="button"], [role="link"], [role="switch"], [role="tab"]';

/** A row or a card that opens with Enter is a stop of its own. */
const STOP = '[tabindex]:not([tabindex="-1"])';

/**
 * Where the focus can stand and Enter does nothing: the part itself, and of a row or a card that opens its first cell.
 * After "Delete" on a row, a second Enter opened the next one.
 */
function quietPlace(el: Element | null | undefined): HTMLElement | null {
  if (!(el instanceof HTMLElement) || !isShown(el) || el.closest(CONTROL)) return null;
  if (!el.matches(STOP)) return el;
  for (const child of el.children) {
    const place = quietPlace(child);
    if (place) return place;
  }
  return null;
}

function hold(el: HTMLElement): void {
  const own = el.hasAttribute('tabindex');
  if (!own) el.setAttribute('tabindex', '-1');
  el.setAttribute(FOCUS_PLACE, '');
  el.addEventListener('blur', () => {
    if (!own) el.removeAttribute('tabindex');
    el.removeAttribute(FOCUS_PLACE);
  }, { once: true });
  el.focus({ preventScroll: true });
}

/** Other parts that move the focus themselves (a form that opens, a window that closes) come first. */
const WAIT_MS = 120;

/** Windows and menus hang on the body: the focus goes there and comes back, so what had it in the page still counts. */
const OVER_THE_PAGE = '[role="dialog"], [role="alertdialog"], [role="menu"], [role="listbox"], [data-radix-popper-content-wrapper]';

/**
 * What was pressed goes away with the press: a card opens another page, a list becomes a form, a step of a wizard
 * follows, a row is deleted. The keyboard focus was gone with it: a screen reader said nothing, and after a page
 * change the next Tab started in the menu.
 *
 * The focus stays at its place: on what stands there now, else on the nearest part around it that is left, and on the
 * main content when the page changed. Focus that is somewhere stays there, and so does a page nobody touched yet.
 *
 * What was only hidden while something new loaded gets the focus back once it is shown again: the arrow keys go on along
 * the tabs.
 *
 * `ready`: false while a page shows something else in place of its main part, such as its loading screen.
 */
export function useFocusInPlace(mainRef: RefObject<HTMLElement | null>, ready = true): void {
  useEffect(() => {
    const main = mainRef.current;
    if (!main) return;
    /** What had the focus last, and the parts around it from the inside out. */
    let last: Element | null = null;
    let around: Element[] = [];
    /** The part that was taken out, and what stood before it. */
    let gone: { from: Element; before: Element | null } | null = null;
    /** Where the page was when it got the focus. */
    let path = '';
    /** What lost the focus, while a place holds it (or nothing yet, when it was only hidden). */
    let away: { from: Focusable; path: string; place: HTMLElement | null } | null = null;
    let timer: ReturnType<typeof setTimeout> | undefined;

    const onFocusIn = (e: FocusEvent) => {
      const el = e.target;
      if (!(el instanceof Element)) return;
      away = null;
      if (!main.contains(el)) {
        if (!el.closest(OVER_THE_PAGE)) last = null; // the menu or the top bar has it now
        return;
      }
      last = el;
      path = window.location.pathname;
      around = [];
      for (let up = el.parentElement; up && up !== main; up = up.parentElement) around.push(up);
      gone = null;
    };
    const onFocusOut = (e: FocusEvent) => {
      if (e.target !== last || e.relatedTarget) return;
      const left = last;
      // A click beside it: nothing is lost. An element that is taken out is gone once this task is over.
      queueMicrotask(() => {
        if (last !== left) return;
        if (isShown(left)) { if (!(left as HTMLButtonElement).disabled) last = null; }
        else if (isFocusable(left) && left.isConnected) away = { from: left, path, place: null };
      });
    };
    /** True when what lost the focus stands there again and has it back. */
    const giveBack = (): boolean => {
      if (!away) return false;
      const { from, place } = away;
      const now = document.activeElement;
      if (now !== place && now && now !== document.body) return false;
      // Another page now: its main content has the focus, not the old card that fades out. A tab changes the address too.
      if (!isShown(from) || (from.getAttribute('role') !== 'tab' && window.location.pathname !== away.path)) return false;
      from.focus({ preventScroll: true });
      return true;
    };
    /** The browser takes the focus from a hidden element only when it draws next, so it may still seem to have it. */
    const lost = () => {
      const now = document.activeElement;
      return last !== null && (!now || now === document.body || now === last) && !isShown(last);
    };

    const land = () => {
      timer = undefined;
      if (giveBack() || !lost()) return;
      const left = around.filter(isShown);
      const part = left[0];
      const from = last;
      const was = path;
      const wait = (place: HTMLElement) => {
        hold(place);
        if (isFocusable(from) && document.activeElement === place) away = { from, path: was, place };
      };
      last = null;
      if (!part) return wait(main);
      const before = gone && gone.from === part ? gone.before : undefined;
      const there = before === undefined ? null : before === null ? part.firstElementChild : before.isConnected ? before.nextElementSibling ?? before : null;
      for (const spot of [there, ...left]) {
        const place = quietPlace(spot);
        if (place) return wait(place);
      }
      wait(main);
    };

    const observer = new MutationObserver((records) => {
      if (giveBack() || !last) return;
      for (const { removedNodes, target, previousSibling } of records) {
        const out = [...removedNodes].some((node) => node === last || around.includes(node as Element));
        if (!out || !(target instanceof Element)) continue;
        let before = previousSibling;
        while (before && !(before instanceof Element)) before = before.previousSibling;
        gone = { from: target, before };
      }
      timer ??= setTimeout(land, WAIT_MS);
    });
    observer.observe(main, { childList: true, subtree: true });
    // A window that closes gives the focus back to its button, which may have gone while it was open.
    observer.observe(document.body, { childList: true });
    document.addEventListener('focusin', onFocusIn);
    document.addEventListener('focusout', onFocusOut);
    return () => {
      clearTimeout(timer);
      observer.disconnect();
      document.removeEventListener('focusin', onFocusIn);
      document.removeEventListener('focusout', onFocusOut);
    };
  }, [mainRef, ready]);
}
