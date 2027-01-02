// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN

/** Marks the place that holds the focus for a moment (useFocusInPlace). It opened nothing (useReturnFocus), and index.css draws no frame around it. */
export const FOCUS_PLACE = 'data-focus-place';

/** What can hold the focus: a chart and the motion grid of a camera are SVG, not HTML. */
export type Focusable = HTMLElement | SVGElement;
export function isFocusable(el: unknown): el is Focusable {
  return el instanceof HTMLElement || el instanceof SVGElement;
}

/**
 * On the page and drawn. A page whose code still loads is not removed: React hides the old one meanwhile
 * (`display: none`), and the browser takes the focus from an element that is hidden, too.
 */
export function isShown(el: Element | null | undefined): el is Focusable {
  if (!isFocusable(el) || !el.isConnected) return false;
  return typeof el.checkVisibility === 'function' ? el.checkVisibility() : true;
}
