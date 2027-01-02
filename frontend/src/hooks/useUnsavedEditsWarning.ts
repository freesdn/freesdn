// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { useEffect } from 'react';
import { useQueryClient } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { useConfirm } from '@/components/ui/confirm-dialog';
import { editsSent, forgetEdits, hasUnsavedEdits, watchField } from '@/lib/unsavedEdits';

export { forgetEdits, hasUnsavedEdits };

/**
 * Ask before a reload or a closed tab throws away typed, unsaved edits.
 *
 * A half-filled form (a new site, a webhook URL, a device's notes, a rule description) vanished without a word on
 * F5, a closed tab or a misclick on the browser's back-to-another-site. The browser's own "Leave site?" question
 * now appears when a text field in a form or dialog holds something other than what it held when it was focused,
 * and nothing has been saved since (lib/unsavedEdits.ts says what counts).
 *
 * A click on an in-app link (the sidebar, a breadcrumb, a row link) asks the same in the app's own dialog; on
 * "Leave page" the edits are forgotten and the click runs again. The browser's Back button is not guarded: that
 * needs a data router (`useBlocker`), and the app uses BrowserRouter.
 */
/** The in-app link a click would follow to another page, if it is one the app handles itself. */
export function leavingLink(e: MouseEvent): HTMLAnchorElement | null {
  if (e.defaultPrevented || e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return null;
  const a = e.target instanceof Element ? e.target.closest('a[href]') : null;
  if (!(a instanceof HTMLAnchorElement) || a.hasAttribute('download')) return null;
  if (a.target && a.target !== '_self') return null;
  const url = new URL(a.href, window.location.href);
  if (url.origin !== window.location.origin) return null;
  if (url.pathname === window.location.pathname && url.search === window.location.search) return null;
  return a;
}

export function useUnsavedEditsWarning(): void {
  const queryClient = useQueryClient();
  const confirm = useConfirm();
  const { t } = useTranslation('common');

  useEffect(() => {
    const onFocus = (e: FocusEvent) => {
      watchField(e.target);
    };
    const onBeforeUnload = (e: BeforeUnloadEvent) => {
      if (!hasUnsavedEdits()) return;
      e.preventDefault();
      // Older browsers need a return value to show the question; its text is not shown.
      e.returnValue = '';
    };
    const onClick = (e: MouseEvent) => {
      const link = leavingLink(e);
      if (!link || !hasUnsavedEdits()) return;
      // Ahead of React Router's own handler: hold the click until the answer is in.
      e.preventDefault();
      e.stopPropagation();
      void confirm({
        title: t('UnsavedEdits.title'),
        description: t('UnsavedEdits.body'),
        confirmLabel: t('UnsavedEdits.leave'),
        cancelLabel: t('UnsavedEdits.stay'),
        destructive: true,
      }).then((leave) => {
        if (!leave) return;
        forgetEdits();
        link.click();
      });
    };
    document.addEventListener('focusin', onFocus, true);
    document.addEventListener('click', onClick, true);
    document.addEventListener('submit', editsSent, true);
    window.addEventListener('beforeunload', onBeforeUnload);
    const unsubscribe = queryClient.getMutationCache().subscribe((event) => {
      if (event.type === 'updated' && event.action.type === 'success') forgetEdits();
    });
    return () => {
      document.removeEventListener('focusin', onFocus, true);
      document.removeEventListener('click', onClick, true);
      document.removeEventListener('submit', editsSent, true);
      window.removeEventListener('beforeunload', onBeforeUnload);
      unsubscribe();
    };
  }, [queryClient, confirm, t]);
}
