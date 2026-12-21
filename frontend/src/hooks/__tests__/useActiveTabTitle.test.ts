// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { renderHook } from '@testing-library/react';
import { afterEach, describe, expect, it } from 'vitest';
import { activeSection, tabName } from '../useActiveTabTitle';
import { BASE_DOCUMENT_TITLE, setDocumentSection, useDocumentTitle } from '../useDocumentTitle';

/**
 * 142 tab addresses shared 31 browser titles (every VPN, Hypervisor and switch tab said "VPN Management", ...).
 * The open tab now goes in front of the page title; the first tab, which the page title names, adds nothing.
 */
function tabBar(html: string): HTMLElement {
  const root = document.createElement('main');
  root.innerHTML = html;
  return root;
}

afterEach(() => setDocumentSection(null));

describe('tab titles', () => {
  it('names the open tab without its count pill or status text', () => {
    const root = tabBar(`
      <div role="tablist">
        <button role="tab" aria-selected="false">Overview</button>
        <button role="tab" aria-selected="true">Ports <span class="rounded-full">28</span></button>
        <button role="tab" aria-selected="false">Agent <span class="sr-only">Online</span></button>
      </div>`);
    expect(activeSection(root)).toBe('Ports');
    expect(tabName(root.querySelectorAll('[role="tab"]')[2])).toBe('Agent');
  });

  it('adds nothing on the first tab or without a tab bar', () => {
    expect(activeSection(tabBar('<div role="tablist"><button role="tab" aria-selected="true">Overview</button><button role="tab" aria-selected="false">Ports</button></div>'))).toBeNull();
    expect(activeSection(tabBar('<h1>Devices</h1>'))).toBeNull();
  });

  it('reads a side menu (Settings) by aria-current, not a breadcrumb or a list item', () => {
    const menu = (current: number) =>
      tabBar(`<nav aria-label="Breadcrumb"><a href="/">Home</a></nav>
        <nav>${['General', 'Security', 'API Keys'].map((n, i) => `<a href="#"${i === current ? ' aria-current="page"' : ''}>${n}</a>`).join('')}</nav>
        <ul><li aria-current="true">Chat 1</li></ul>`);
    expect(activeSection(menu(1))).toBe('Security');
    expect(activeSection(menu(0))).toBeNull();
  });

  it('puts the tab in front of the page title', () => {
    const { unmount } = renderHook(() => useDocumentTitle('VPN Management'));
    setDocumentSection('Tunnels');
    expect(document.title).toBe(`Tunnels · VPN Management · ${BASE_DOCUMENT_TITLE}`);
    setDocumentSection(null);
    expect(document.title).toBe(`VPN Management · ${BASE_DOCUMENT_TITLE}`);
    unmount();
    expect(document.title).toBe(BASE_DOCUMENT_TITLE);
  });
});
