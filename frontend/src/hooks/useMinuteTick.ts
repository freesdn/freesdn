// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { useSyncExternalStore } from 'react';

const listeners = new Set<() => void>();
let minute = Math.floor(Date.now() / 60_000);
let timer: ReturnType<typeof setTimeout> | undefined;

function schedule(): void {
  // Wake on the next minute boundary, so every "5m ago" on the page moves on together.
  timer = setTimeout(() => {
    minute = Math.floor(Date.now() / 60_000);
    listeners.forEach((listener) => listener());
    schedule();
  }, 60_000 - (Date.now() % 60_000) + 50);
}

function subscribe(listener: () => void): () => void {
  listeners.add(listener);
  if (listeners.size === 1) {
    minute = Math.floor(Date.now() / 60_000);
    schedule();
  }
  return () => {
    listeners.delete(listener);
    if (!listeners.size) clearTimeout(timer);
  };
}

/**
 * Re-renders the calling component once a minute, so "just now" and "5m ago" keep up with the clock.
 *
 * Relative times were worked out once and then stood still: a page left open (the dashboard on a wall, the alert
 * list during an incident) kept saying an alert came "just now" an hour later, unless something else happened to
 * re-render it. Call it in each component that writes a relative time; one shared timer serves them all.
 */
export function useMinuteTick(): number {
  return useSyncExternalStore(subscribe, () => minute, () => minute);
}
