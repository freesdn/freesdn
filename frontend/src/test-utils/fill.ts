// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import type { UserEvent } from '@testing-library/user-event';

/**
 * Put `text` into a field the way a user pasting it would: focus the field, then one paste. `user.type` sends a
 * keydown, keypress, input and keyup per character, and each re-renders the component under test; on a whole page
 * (FirewallPage, BackupsPage) that was about 10 ms a character alone and several times that in a loaded full run,
 * which pushed tests past the 5 s limit. Use `user.type` only where the per-key behaviour is what the test checks.
 */
export async function fillIn(user: UserEvent, field: Element, text: string): Promise<void> {
  await user.click(field);
  await user.paste(text);
}
