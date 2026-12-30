// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { useState } from 'react';

/**
 * Which entry of a list a page shows: the picked one, and before anything is picked the first one. "The first" is
 * chosen once and then kept by its id. Taken by place at every render, the page changed to another controller when the
 * list was read again in another order or with a new entry before it, and an open dialog sent its action there.
 *
 * Another entry is shown only when the kept one has left the list. Empty when the list is.
 */
export function useKeptChoice(ids: readonly string[], picked?: string | null): string {
  const [kept, setKept] = useState('');
  const shown = (picked && ids.includes(picked) ? picked : ids.includes(kept) ? kept : ids[0]) ?? '';
  if (shown && shown !== kept) setKept(shown);
  return shown;
}
