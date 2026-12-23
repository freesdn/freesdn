// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { alreadyExisted } from './alreadyExisted';

/**
 * What the server says about a successful gateway write beyond "it worked", or null. Its message is English and mostly
 * plain success ("OK", "Rule updated and applied"), which the page says in the user's language; a warning is added after
 * a semicolon or in brackets ("...; WireGuard is switched off on this pfSense, so it takes effect once ...",
 * "... (without a TLS key: ...)") and was dropped by the dialogs. The reply has no field of its own for a warning.
 */
export function serverNote(res: unknown): string | null {
  const body = (res as { data?: { message?: unknown } } | null | undefined)?.data;
  const message = typeof body?.message === 'string' ? body.message.trim() : '';
  if (!message || alreadyExisted(res)) return null;
  return /;\s|\s\(.*\)/.test(message) ? message : null;
}

/** The toast of a saved change: the translated line, with the server's note under it when it has one. */
export function saveToast(res: unknown, done: string, successTitle: string): { title: string; description: string } {
  const note = serverNote(res);
  return note ? { title: done, description: note } : { title: successTitle, description: done };
}
