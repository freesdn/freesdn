// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import type { MouseEvent } from 'react';

/**
 * `onClickCapture` for a dialog, sheet, menu or popover that fades out: it stays on the page for that moment, and a
 * second click on "Reboot" or "Sync now" sent the request twice. Enter on a focused button is a click too.
 */
export function dropClicksWhileClosing(event: MouseEvent<HTMLElement>): void {
  if (event.currentTarget.dataset.state !== 'closed') return;
  event.preventDefault();
  event.stopPropagation();
}
