// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { act } from '@testing-library/react';

/**
 * Lets everything run that is under way: an answer, what React Query passes on, what React draws, and what that starts
 * in turn. It counts turns of the event loop and not milliseconds, so a busy machine takes longer and sees the same.
 *
 * This is for what must NOT come. What must come is waited for with `findBy` or `waitFor`, and a timer of a component
 * is moved on with fake timers.
 */
export async function turns(count = 12): Promise<void> {
  for (let i = 0; i < count; i += 1) await act(async () => { await new Promise((next) => { setTimeout(next, 0); }); });
}
