// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { useEffect } from 'react';

// The tab title the app ships with (index.html), read once so every page can name itself in front of it.
export const BASE_DOCUMENT_TITLE =
  typeof document !== 'undefined' && document.title ? document.title : 'FreeSDN';

// The page's own title (PageHeader) and the tab open on it (MainLayout's useActiveTabTitle), composed as
// `<tab> · <page> · FreeSDN`.
let pageTitle: string | null = null;
let sectionTitle: string | null = null;

function applyDocumentTitle(): void {
  document.title = [sectionTitle, pageTitle, BASE_DOCUMENT_TITLE].filter(Boolean).join(' · ');
}

/**
 * Name the page in the browser tab, history and the screen-reader page announcement
 * (WCAG 2.4.2) as `<title> · FreeSDN`; an empty title keeps the base title. The base
 * title comes back when the page unmounts.
 */
export function useDocumentTitle(title: string | null | undefined): void {
  useEffect(() => {
    pageTitle = title || null;
    applyDocumentTitle();
    return () => {
      pageTitle = null;
      applyDocumentTitle();
    };
  }, [title]);
}

/**
 * Name the open tab in front of the page title (`Tunnels · VPN Management · FreeSDN`), so 142 tab addresses no
 * longer share 31 titles in history and the browser's tab strip. `null` drops it.
 */
export function setDocumentSection(section: string | null): void {
  if (section === sectionTitle) return;
  sectionTitle = section;
  applyDocumentTitle();
}
