// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * What somebody typed on this page and has not saved yet: text fields in a form or dialog that hold something other
 * than what they held when they were focused. Search boxes, filters and toggles do not count.
 *
 * A sent form counts as saved until the server refuses it. It used to be forgotten with the press of the button, so
 * after a save that failed (no connection, a name that is taken) the page was left without a question.
 */
const TEXT_TYPES = new Set(['', 'text', 'email', 'url', 'tel', 'number', 'password', 'textarea']);
const BOX = 'form, [role="dialog"], [role="alertdialog"]';

type Field = HTMLInputElement | HTMLTextAreaElement;

interface Edit {
  /** What the field held before. */
  before: string;
  /** The outermost form or dialog around it: a wizard takes a field away with its step, and the text is still in use. */
  box: Element;
}

const touched = new Map<Field, Edit>();
/** The edits of a form that was just sent. */
const sent = new Map<Field, Edit>();

function outerBox(el: Element): Element | null {
  let box: Element | null = null;
  for (let at = el.closest(BOX); at; at = at.parentElement?.closest(BOX) ?? null) box = at;
  return box;
}

function isEditableField(el: EventTarget | null): el is Field {
  if (!(el instanceof HTMLInputElement || el instanceof HTMLTextAreaElement)) return false;
  const type = el instanceof HTMLTextAreaElement ? 'textarea' : el.getAttribute('type') ?? '';
  if (!TEXT_TYPES.has(type) || el.readOnly || el.disabled) return false;
  return !el.closest('[data-remembered-search], [role="search"], [role="searchbox"]');
}

/** Called when a field gets the focus: from here on it is known what it held before. */
export function watchField(el: EventTarget | null): void {
  if (!isEditableField(el) || touched.has(el)) return;
  const box = outerBox(el);
  if (box) touched.set(el, { before: sent.get(el)?.before ?? el.value, box });
}

export function hasUnsavedEdits(): boolean {
  for (const [el, edit] of touched) {
    if (!el.isConnected && !edit.box.isConnected) touched.delete(el);
    else if (el.value !== edit.before) return true;
  }
  // Sent, but the form itself found a mistake in it and nothing went to the server.
  for (const [el, edit] of sent) {
    if (!el.isConnected) sent.delete(el);
    else if (el.value !== edit.before && el.closest('form')?.querySelector('[aria-invalid="true"]')) return true;
  }
  return false;
}

export function forgetEdits(): void {
  touched.clear();
  sent.clear();
}

export function editsSent(): void {
  touched.forEach((edit, el) => sent.set(el, edit));
  touched.clear();
}

export function editsTaken(): void {
  sent.clear();
}

export function editsRefused(): void {
  sent.forEach((edit, el) => touched.set(el, edit));
  sent.clear();
}
