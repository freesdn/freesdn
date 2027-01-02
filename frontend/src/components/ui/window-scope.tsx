// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { createContext, useContext } from 'react';

/**
 * What the windows of a page act on, in words ("Cluster: Home"). A page that shows one of several sets it once, and
 * each dialog and each question of the page then says it under its description. Null, the default, says nothing.
 */
export const WindowScope = createContext<string | null>(null);

/** The line itself, for a description. */
export function WindowScopeLine({ scope }: { scope?: string | null }) {
  const ofPage = useContext(WindowScope);
  const text = scope ?? ofPage;
  return text ? <span className="mt-1 block font-sans text-sm font-medium text-foreground wrap-anywhere">{text}</span> : null;
}
