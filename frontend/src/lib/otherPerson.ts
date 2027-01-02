// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A page that belonged to somebody else was loaded again, because another person signed in to this browser in another
 * tab. The page that opens then says so. Only that it happened is kept, in this tab: not who, and nothing that was typed.
 */
const KEY = 'freesdn-other-person';

export function sayOtherPerson(): void {
  try { sessionStorage.setItem(KEY, '1'); } catch { /* No storage: the page is loaded again without a word. */ }
}

export function hasOtherPersonCome(): boolean {
  try { return sessionStorage.getItem(KEY) !== null; } catch { return false; }
}

export function forgetOtherPerson(): void {
  try { sessionStorage.removeItem(KEY); } catch { /* Nothing was kept either. */ }
}
