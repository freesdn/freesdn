// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { afterEach, describe, expect, it } from 'vitest';
import { hintIconButtons } from '../useIconButtonHints';

/**
 * Icon-only buttons (each row's "More actions", pagination, the sidebar's collapse) showed nothing on hover. They
 * now show their accessible name; controls with text, their own title or a tooltip are left alone.
 */
afterEach(() => {
  document.body.innerHTML = '';
});

const svg = '<svg aria-hidden="true"></svg>';
const el = (id: string) => document.getElementById(id)!;

describe('hintIconButtons', () => {
  it('shows an icon-only button its aria-label or screen-reader text on hover', () => {
    document.body.innerHTML = `<button id="a" aria-label="More actions">${svg}</button>
      <a id="b" href="/x">${svg}<span class="sr-only">Download</span></a>`;
    hintIconButtons(document.body);
    expect(el('a').title).toBe('More actions');
    expect(el('b').title).toBe('Download');
  });

  it('leaves buttons with visible text, their own title or a tooltip alone', () => {
    document.body.innerHTML = `<button id="a" aria-label="Save changes">${svg} Save</button>
      <button id="b" aria-label="Delete" title="Delete this rule">${svg}</button>
      <button id="c" aria-label="Info" data-state="closed">${svg}</button>`;
    hintIconButtons(document.body);
    expect(el('a').hasAttribute('title')).toBe(false);
    expect(el('b').title).toBe('Delete this rule');
    expect(el('c').hasAttribute('title')).toBe(false);
  });

  it('follows a name that changes and still hints a menu trigger', () => {
    document.body.innerHTML = `<button id="a" aria-label="Collapse sidebar">${svg}</button>
      <button id="m" aria-label="Actions for VLAN 10" aria-haspopup="menu" aria-expanded="false" data-state="closed">${svg}</button>`;
    hintIconButtons(document.body);
    el('a').setAttribute('aria-label', 'Expand sidebar');
    hintIconButtons(document.body);
    expect(el('a').title).toBe('Expand sidebar');
    expect(el('m').title).toBe('Actions for VLAN 10');
  });
});
